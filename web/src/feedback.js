import { createContext, useContext } from 'react';

export const FeedbackContext = createContext(null);

/** toast(message) shows a short notice; confirm({title, body, action}) resolves to true or false. */
export const useFeedback = () => useContext(FeedbackContext);
